//! Strict IPv4/IPv6 CIDR parsing and overlap checks for VPN `routes` and `synthetic_prefix`.

use crate::profile_store::StoredProfileRow;

/// Parsed IPv4 or IPv6 CIDR prefix for route and synthetic-prefix validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CidrPrefix {
    V4 { network: u32, len: u8 },
    V6 { network: u128, len: u8 },
}

impl CidrPrefix {
    /// Parses a CIDR string (`<ip>/<prefix_len>`) with strict IPv4 (`0..=32`) or IPv6
    /// (`0..=128`) bounds matching Go's `netip.ParsePrefix`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let Some((addr_str, len_str)) = trimmed.split_once('/') else {
            return Err(format!(
                "invalid CIDR {raw:?}: expected `<ip>/<prefix_len>`"
            ));
        };
        if len_str.is_empty()
            || !len_str.bytes().all(|b| b.is_ascii_digit())
            || (len_str.len() > 1 && len_str.starts_with('0'))
        {
            return Err(format!(
                "invalid CIDR {raw:?}: prefix length {len_str:?} is not a valid decimal length"
            ));
        }
        let addr: std::net::IpAddr = addr_str.parse().map_err(|_| {
            format!("invalid CIDR {raw:?}: {addr_str:?} is not a valid IPv4 or IPv6 address")
        })?;
        match addr {
            std::net::IpAddr::V4(v4) => {
                let len: u8 = len_str.parse().map_err(|_| {
                    format!("invalid CIDR {raw:?}: IPv4 prefix length must be 0..=32")
                })?;
                if len > 32 {
                    return Err(format!(
                        "invalid CIDR {raw:?}: IPv4 prefix length {len} exceeds 32"
                    ));
                }
                let mask = if len == 0 { 0 } else { !0u32 << (32 - len) };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    len,
                })
            }
            std::net::IpAddr::V6(v6) => {
                let len: u8 = len_str.parse().map_err(|_| {
                    format!("invalid CIDR {raw:?}: IPv6 prefix length must be 0..=128")
                })?;
                if len > 128 {
                    return Err(format!(
                        "invalid CIDR {raw:?}: IPv6 prefix length {len} exceeds 128"
                    ));
                }
                let mask = if len == 0 { 0 } else { !0u128 << (128 - len) };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    len,
                })
            }
        }
    }

    /// Returns whether two CIDR prefixes share any IP address.
    #[must_use]
    pub fn overlaps(self, other: Self) -> bool {
        match (self, other) {
            (
                Self::V4 {
                    network: a,
                    len: la,
                },
                Self::V4 {
                    network: b,
                    len: lb,
                },
            ) => {
                let min_len = la.min(lb);
                let mask = if min_len == 0 {
                    0
                } else {
                    !0u32 << (32 - min_len)
                };
                (a & mask) == (b & mask)
            }
            (
                Self::V6 {
                    network: a,
                    len: la,
                },
                Self::V6 {
                    network: b,
                    len: lb,
                },
            ) => {
                let min_len = la.min(lb);
                let mask = if min_len == 0 {
                    0
                } else {
                    !0u128 << (128 - min_len)
                };
                (a & mask) == (b & mask)
            }
            _ => false,
        }
    }

    /// Returns whether `self` (supernet) completely contains `other` (subnet).
    #[must_use]
    pub fn contains(self, other: Self) -> bool {
        match (self, other) {
            (
                Self::V4 {
                    network: a,
                    len: la,
                },
                Self::V4 {
                    network: b,
                    len: lb,
                },
            ) => {
                if la > lb {
                    return false;
                }
                let mask = if la == 0 { 0 } else { !0u32 << (32 - la) };
                (b & mask) == a
            }
            (
                Self::V6 {
                    network: a,
                    len: la,
                },
                Self::V6 {
                    network: b,
                    len: lb,
                },
            ) => {
                if la > lb {
                    return false;
                }
                let mask = if la == 0 { 0 } else { !0u128 << (128 - la) };
                (b & mask) == a
            }
            _ => false,
        }
    }
}

/// Normalizes a CIDR prefix (`10.0.0.0/8`, `fd00::/48`) or bare host IP (`10.0.0.1` ->
/// `10.0.0.1/32`, `fd00::1` -> `fd00::1/128`), rejecting malformed prefixes and non-IP inputs.
pub fn normalize_cidr_or_host_route(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if !trimmed.contains('/')
        && let Ok(ip) = trimmed.parse::<std::net::IpAddr>()
    {
        return Ok(match ip {
            std::net::IpAddr::V4(v4) => format!("{v4}/32"),
            std::net::IpAddr::V6(v6) => format!("{v6}/128"),
        });
    }
    CidrPrefix::parse(trimmed)?;
    Ok(trimmed.to_owned())
}

/// Validates, trims, and normalizes every route CIDR or bare host IP in `routes`.
pub fn validate_routes(routes: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(routes.len());
    for raw in routes {
        let normalized = normalize_cidr_or_host_route(raw)
            .map_err(|e| format!("invalid route CIDR {raw:?}: {e}"))?;
        out.push(normalized);
    }
    Ok(out)
}

/// Validates `synthetic_prefix` (if present) and ensures it does not overlap any other existing
/// profile's `synthetic_prefix`.
pub fn validate_synthetic_prefix(
    profile_id: &str,
    synthetic_prefix: Option<&str>,
    existing: &[StoredProfileRow],
) -> Result<Option<String>, String> {
    let Some(raw) = synthetic_prefix.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let parsed =
        CidrPrefix::parse(raw).map_err(|e| format!("invalid synthetic_prefix {raw:?}: {e}"))?;
    for other in existing {
        if other.id == profile_id {
            continue;
        }
        if let Some(other_raw) = other
            .synthetic_prefix
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && let Ok(other_cidr) = CidrPrefix::parse(other_raw)
            && parsed.overlaps(other_cidr)
        {
            return Err(format!(
                "synthetic_prefix {raw:?} for profile {profile_id:?} overlaps existing profile {:?} ({other_raw:?})",
                other.id
            ));
        }
    }
    Ok(Some(raw.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile_store::{VpnMfaMode, VpnRoutingMode};
    use crate::profiles::VpnDriver;

    #[test]
    fn validates_routes_and_non_overlapping_synthetic_prefixes() {
        assert_eq!(
            validate_routes(&["10.20.0.0/16".into(), "fd00:1::/48".into()]),
            Ok(vec!["10.20.0.0/16".into(), "fd00:1::/48".into()])
        );
        for bad in [
            "not/a/cidr",
            "300.0.0.0/8",
            "999.0.0.0/8",
            "/",
            "10.0.0.0/33",
            "10.0.0.0/08",
            "fd00::/129",
            "not-a-cidr",
            "",
        ] {
            let err = validate_routes(&[bad.into()])
                .expect_err(&format!("route {bad:?} must be rejected"));
            assert!(
                err.contains(bad),
                "error must name rejected CIDR {bad:?}: {err}"
            );
        }

        for bad in ["not/a/cidr", "300.0.0.0/8", "/", "not-a-cidr"] {
            assert!(
                validate_synthetic_prefix("work", Some(bad), &[]).is_err(),
                "synthetic_prefix {bad:?} must be rejected"
            );
        }

        let existing = vec![StoredProfileRow {
            id: "corp-a".into(),
            driver: VpnDriver::WireGuard,
            placement: "local".into(),
            default: false,
            state: "off".into(),
            switched_off: false,
            enabled: true,
            routing_mode: VpnRoutingMode::SplitGateway,
            remote: None,
            protocol: None,
            domains: Vec::new(),
            routes: Vec::new(),
            dns: Vec::new(),
            synthetic_prefix: Some("198.18.0.0/16".into()),
            socks_addr: None,
            http_addr: None,
            mfa_mode: VpnMfaMode::Auto,
            otp_binding: None,
            password_binding: None,
            has_config_file: false,
            has_credentials: false,
            username: None,
            attempt_id: None,
            challenge_prompt: None,
            problem: None,
            local_routing_state: None,
            local_routing_problem: None,
            phase: None,
            phase_since: None,
            problem_code: None,
            next_action: None,
        }];

        let same_overlap = validate_synthetic_prefix("corp-b", Some("198.18.0.0/16"), &existing)
            .expect_err("identical prefix on another profile must be refused");
        assert!(same_overlap.contains("overlaps") && same_overlap.contains("corp-a"));

        let subnet_overlap = validate_synthetic_prefix("corp-b", Some("198.18.10.0/24"), &existing)
            .expect_err("subnet overlap must be refused");
        assert!(subnet_overlap.contains("overlaps") && subnet_overlap.contains("corp-a"));

        let supernet_overlap =
            validate_synthetic_prefix("corp-b", Some("198.18.0.0/15"), &existing)
                .expect_err("supernet overlap must be refused");
        assert!(supernet_overlap.contains("overlaps") && supernet_overlap.contains("corp-a"));

        assert_eq!(
            validate_synthetic_prefix("corp-a", Some("198.18.0.0/16"), &existing),
            Ok(Some("198.18.0.0/16".into()))
        );
        assert_eq!(
            validate_synthetic_prefix("corp-b", Some("198.19.0.0/16"), &existing),
            Ok(Some("198.19.0.0/16".into()))
        );
    }

    #[test]
    fn cidr_prefix_containment_checks_supernets_strictly() {
        let p16 = CidrPrefix::parse("198.18.0.0/16").unwrap();
        let p15 = CidrPrefix::parse("198.18.0.0/15").unwrap();
        let p20a = CidrPrefix::parse("198.18.0.0/20").unwrap();
        let p20b = CidrPrefix::parse("198.18.16.0/20").unwrap();
        let p19 = CidrPrefix::parse("198.19.0.0/16").unwrap();

        assert!(p16.contains(p16));
        assert!(p16.contains(p20a));
        assert!(p16.contains(p20b));
        assert!(!p16.contains(p19));
        assert!(!p16.contains(p15));
        assert!(!p20a.contains(p20b));
        assert!(p15.contains(p16));
        assert!(p15.contains(p19));
    }

    #[test]
    fn normalizes_bare_host_ips_and_validates_cidrs() {
        assert_eq!(
            normalize_cidr_or_host_route("10.0.0.1"),
            Ok("10.0.0.1/32".into())
        );
        assert_eq!(
            normalize_cidr_or_host_route(" fd00::1 "),
            Ok("fd00::1/128".into())
        );
        assert_eq!(
            normalize_cidr_or_host_route("10.20.0.0/16"),
            Ok("10.20.0.0/16".into())
        );
        assert!(normalize_cidr_or_host_route("corp.example").is_err());
        assert!(normalize_cidr_or_host_route("10.0.0.0/33").is_err());
        assert_eq!(
            validate_routes(&["10.0.0.1".into(), "fd00::1".into(), "10.20.0.0/16".into()]),
            Ok(vec![
                "10.0.0.1/32".into(),
                "fd00::1/128".into(),
                "10.20.0.0/16".into(),
            ])
        );
    }
}
