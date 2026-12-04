//! CIDR route and `synthetic_prefix` validation for persisted VPN profiles, mirroring
//! `runtime/internal/multivpn/types.go`.

use super::StoredConfigProfile;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CidrPrefix {
    V4 { network: u32, bits: u8 },
    V6 { network: u128, bits: u8 },
}

impl CidrPrefix {
    fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (addr_str, prefix_str) = trimmed
            .split_once('/')
            .ok_or_else(|| format!("missing '/<prefix>' in {raw:?}"))?;
        if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid prefix length in {raw:?}"));
        }
        let addr: std::net::IpAddr = addr_str
            .parse()
            .map_err(|e| format!("invalid IP address in {raw:?}: {e}"))?;
        let bits: u8 = prefix_str
            .parse()
            .map_err(|_| format!("invalid prefix length in {raw:?}"))?;
        match addr {
            std::net::IpAddr::V4(v4) => {
                if bits > 32 {
                    return Err(format!("IPv4 prefix length {bits} exceeds 32 in {raw:?}"));
                }
                let mask = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    bits,
                })
            }
            std::net::IpAddr::V6(v6) => {
                if bits > 128 {
                    return Err(format!("IPv6 prefix length {bits} exceeds 128 in {raw:?}"));
                }
                let mask = if bits == 0 { 0 } else { !0u128 << (128 - bits) };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    bits,
                })
            }
        }
    }

    fn overlaps(self, other: Self) -> bool {
        match (self, other) {
            (
                Self::V4 {
                    network: a,
                    bits: ab,
                },
                Self::V4 {
                    network: b,
                    bits: bb,
                },
            ) => {
                let min_bits = ab.min(bb);
                let mask = if min_bits == 0 {
                    0
                } else {
                    !0u32 << (32 - min_bits)
                };
                (a & mask) == (b & mask)
            }
            (
                Self::V6 {
                    network: a,
                    bits: ab,
                },
                Self::V6 {
                    network: b,
                    bits: bb,
                },
            ) => {
                let min_bits = ab.min(bb);
                let mask = if min_bits == 0 {
                    0
                } else {
                    !0u128 << (128 - min_bits)
                };
                (a & mask) == (b & mask)
            }
            _ => false,
        }
    }
}

pub(super) fn validate_profile_cidrs(
    id: &str,
    routes: &[String],
    synthetic_prefix: Option<&str>,
    existing_profiles: &[StoredConfigProfile],
) -> Result<(), String> {
    for route in routes {
        CidrPrefix::parse(route).map_err(|e| {
            format!("SW_ARGUMENTS_INVALID: vpn {id:?}: invalid route CIDR {route:?}: {e}")
        })?;
    }
    if let Some(raw) = synthetic_prefix.map(str::trim).filter(|s| !s.is_empty()) {
        let prefix = CidrPrefix::parse(raw).map_err(|e| {
            format!("SW_ARGUMENTS_INVALID: vpn {id:?}: invalid synthetic_prefix {raw:?}: {e}")
        })?;
        for other in existing_profiles {
            if other.id == id {
                continue;
            }
            let Some(other_raw) = other
                .synthetic_prefix
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            if let Ok(other_prefix) = CidrPrefix::parse(other_raw)
                && prefix.overlaps(other_prefix)
            {
                return Err(format!(
                    "SW_ARGUMENTS_INVALID: vpn {id:?} synthetic_prefix {raw} overlaps vpn {:?} ({other_raw})",
                    other.id
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use sw_compute::Clock;
    use sw_family_vpn::{ProfileUpsertRequest, VpnDriver, VpnProfileStore, VpnRoutingMode};
    use sw_kernel::EffectFuture;

    use super::super::HostVpnProfileStore;

    #[derive(Debug)]
    struct FixedClock;
    impl Clock for FixedClock {
        fn now(&self) -> jiff::Timestamp {
            "2026-12-02T22:00:00Z".parse().expect("ts")
        }
        fn sleep(&self, _duration: jiff::SignedDuration) -> EffectFuture<'_, ()> {
            Box::pin(async {})
        }
    }

    fn base_upsert(id: &str) -> ProfileUpsertRequest {
        ProfileUpsertRequest {
            id: id.into(),
            driver: VpnDriver::WireGuard,
            config_content: None,
            config_file: None,
            target: None,
            protocol: None,
            routing_mode: Some(VpnRoutingMode::ProxyOnly),
            username: None,
            password: None,
            passphrase: None,
            clear_credentials: false,
            mfa_mode: None,
            otp_binding: None,
            clear_otp_binding: false,
            password_binding: None,
            clear_password_binding: false,
            domains: Vec::new(),
            routes: Vec::new(),
            dns: Vec::new(),
            synthetic_prefix: None,
            socks_listen: None,
            http_listen: None,
            mtu: None,
            priority: 10,
            enabled: true,
            make_default: false,
        }
    }

    #[tokio::test]
    async fn upsert_rejects_invalid_route_and_synthetic_prefix_cidrs_before_writing_vpns_yaml() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());

        for bad_route in [
            "not/a/cidr",
            "300.0.0.0/8",
            "999.0.0.0/8",
            "10.0.0.0/33",
            "2001:db8::/129",
            "/",
            "",
            "10.0.0.1",
            "10.0.0.0/-1",
            "10.0.0.0/8/16",
        ] {
            let mut req = base_upsert("bad-routes");
            req.routes = vec![bad_route.into()];
            let err = store
                .upsert(req)
                .await
                .expect_err(&format!("route {bad_route:?} must be refused"));
            assert!(err.contains("SW_ARGUMENTS_INVALID"), "{err}");
            assert!(err.contains("invalid route CIDR"), "{err}");
        }

        for bad_prefix in ["not-a-cidr", "300.0.0.0/16", "100.64.0.0/33", "/"] {
            let mut req = base_upsert("bad-prefix");
            req.synthetic_prefix = Some(bad_prefix.into());
            let err = store
                .upsert(req)
                .await
                .expect_err(&format!("synthetic_prefix {bad_prefix:?} must be refused"));
            assert!(err.contains("SW_ARGUMENTS_INVALID"), "{err}");
            assert!(err.contains("invalid synthetic_prefix"), "{err}");
        }

        assert!(
            !dir.path().join("vpns.yaml").exists(),
            "refused upserts must never write vpns.yaml"
        );
    }

    #[tokio::test]
    async fn upsert_rejects_overlapping_synthetic_prefixes_and_allows_disjoint_ipv4_and_ipv6() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = HostVpnProfileStore::new(dir.path(), Arc::new(FixedClock), Vec::new());

        let mut p1 = base_upsert("corp-a");
        p1.routes = vec!["10.42.0.0/16".into(), "fd00:1::/48".into()];
        p1.synthetic_prefix = Some("100.64.0.0/16".into());
        store.upsert(p1).await.expect("first valid profile");

        for overlapping in ["100.64.0.0/16", "100.64.5.0/24", "100.64.0.0/10"] {
            let mut p2 = base_upsert("corp-b");
            p2.synthetic_prefix = Some(overlapping.into());
            let err = store
                .upsert(p2)
                .await
                .expect_err(&format!("overlapping prefix {overlapping} must be refused"));
            assert!(err.contains("SW_ARGUMENTS_INVALID"), "{err}");
            assert!(err.contains("overlaps"), "{err}");
        }

        let mut p1_update = base_upsert("corp-a");
        p1_update.synthetic_prefix = Some("100.64.1.0/24".into());
        store
            .upsert(p1_update)
            .await
            .expect("self-update may adjust own prefix");

        let mut p2_ok = base_upsert("corp-b");
        p2_ok.synthetic_prefix = Some("100.65.0.0/16".into());
        let (_, rows) = store
            .upsert(p2_ok)
            .await
            .expect("disjoint synthetic_prefix succeeds");
        assert_eq!(rows.len(), 2);
    }
}
