//! Pure network planning, nftables JSON generation, dnsmasq rendering, and `ip -json` parsing.

use std::net::Ipv4Addr;
use std::path::Path;

use serde_json::{Value, json};
use sw_machined_core::error::{CoreError, CoreResult};
use sw_machined_core::fs::sha256_hex;
use sw_machined_core::wire::{NetworkLeaseRecord, NetworkRequest, NetworkTopologyRecord};

use crate::traits::{
    NETWORK_BRIDGE, NetworkBlocker, NetworkFirewallPlan, NetworkLink, NetworkPlan,
    NetworkServicePlan, NetworkSnapshot, valid_hex_id,
};

/// Builds the declarative `nftables` JSON batch for `topology` and `leases`.
pub(crate) fn build_nft_plan(
    topology: &NetworkTopologyRecord,
    leases: &[NetworkLeaseRecord],
) -> CoreResult<NetworkFirewallPlan> {
    if !valid_hex_id(&topology.id) {
        return Err(CoreError::invalid(
            "SW_NETWORK_ID",
            "invalid network topology identifier",
        ));
    }
    let table_name = format!("forge_{}", &topology.id[..16]);
    let bridge = &topology.bridge;
    let subnet = &topology.spec.subnet;
    let gateway = &topology.gateway;

    let mut rules = vec![
        json!({"add": {"table": {"family": "ip", "name": table_name}}}),
        json!({"add": {"chain": {"family": "ip", "table": table_name, "name": "forward", "type": "filter", "hook": "forward", "priority": 0, "policy": "accept"}}}),
        json!({"add": {"chain": {"family": "ip", "table": table_name, "name": "postrouting", "type": "nat", "hook": "postrouting", "priority": 100, "policy": "accept"}}}),
        json!({"add": {"rule": {"family": "ip", "table": table_name, "chain": "forward", "expr": [
            {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": bridge}},
            {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": bridge}},
            {"drop": null}
        ]}}}),
    ];
    for lease in leases {
        rules.push(json!({"add": {"rule": {"family": "ip", "table": table_name, "chain": "forward", "expr": [
            {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": lease.tap}},
            {"match": {"op": "!=", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": lease.address}},
            {"drop": null}
        ]}}}));
    }
    rules.push(json!({"add": {"rule": {"family": "ip", "table": table_name, "chain": "postrouting", "expr": [
        {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": subnet}},
        {"match": {"op": "!=", "left": {"meta": {"key": "oifname"}}, "right": bridge}},
        {"masquerade": null}
    ]}}}));
    rules.push(json!({"add": {"table": {"family": "bridge", "name": table_name}}}));
    rules.push(json!({"add": {"chain": {"family": "bridge", "table": table_name, "name": "filter", "type": "filter", "hook": "forward", "priority": -200, "policy": "accept"}}}));
    for lease in leases {
        rules.push(json!({"add": {"rule": {"family": "bridge", "table": table_name, "chain": "filter", "expr": [
            {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": lease.tap}},
            {"match": {"op": "!=", "left": {"payload": {"protocol": "ether", "field": "saddr"}}, "right": lease.mac}},
            {"drop": null}
        ]}}}));
    }
    let nft_json = serde_json::to_string(&json!({"nftables": rules}))?;
    let policy_sha256 = sha256_hex(nft_json.as_bytes());
    Ok(NetworkFirewallPlan {
        network_id: topology.id.clone(),
        host_boot_id: topology.host_boot_id.clone(),
        bridge: bridge.clone(),
        subnet: subnet.clone(),
        gateway: gateway.clone(),
        table_name,
        nft_json,
        policy_sha256,
    })
}

/// Builds the deterministic `dnsmasq` config and systemd unit for `topology`.
pub(crate) fn build_dnsmasq_plan(
    state_dir: &Path,
    topology: &NetworkTopologyRecord,
    leases: &[NetworkLeaseRecord],
    generation: &str,
) -> CoreResult<NetworkServicePlan> {
    if !valid_hex_id(&topology.id) {
        return Err(CoreError::invalid(
            "SW_NETWORK_ID",
            "invalid network topology identifier",
        ));
    }
    let (base, _bits) = parse_ipv4_cidr(&topology.spec.subnet)?;
    let o = base.octets();
    let range_start = Ipv4Addr::new(o[0], o[1], o[2], 10);
    let range_end = Ipv4Addr::new(o[0], o[1], o[2], 250);
    let mut config = format!(
        "bind-interfaces\n\
         interface={bridge}\n\
         except-interface=lo\n\
         no-resolv\n\
         no-hosts\n\
         server=127.0.0.53\n\
         domain=forge.test\n\
         local=/forge.test/\n\
         dhcp-range={range_start},{range_end},255.255.255.0,12h\n\
         dhcp-option=option:router,{gw}\n\
         dhcp-option=option:dns-server,{gw}\n\
         txt-record=_forge-generation.forge.test,{generation}\n",
        bridge = topology.bridge,
        gw = topology.gateway,
    );
    for lease in leases {
        config.push_str(&format!(
            "dhcp-host={},{},{}\n",
            lease.mac, lease.address, lease.name
        ));
    }
    let config_sha256 = sha256_hex(config.as_bytes());
    let unit_name = format!("forge-net-{}.service", topology.id);
    let conf_path = state_dir
        .join("network")
        .join(&topology.id)
        .join("dnsmasq.conf");
    let unit = format!(
        "[Unit]\n\
         Description=Forge network services {id}\n\
         After=systemd-resolved.service\n\
         \n\
         [Service]\n\
         ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file={conf}\n\
         Restart=on-failure\n\
         UMask=0077\n",
        id = topology.id,
        conf = conf_path.display()
    );
    Ok(NetworkServicePlan {
        network_id: topology.id.clone(),
        host_boot_id: topology.host_boot_id.clone(),
        bridge: topology.bridge.clone(),
        gateway: topology.gateway.clone(),
        domain: "forge.test".to_owned(),
        generation: generation.to_owned(),
        unit_name,
        config,
        config_sha256,
        unit,
    })
}

/// Computes a deterministic subnet, gateway, and MTU plan avoiding occupied prefixes.
pub(crate) fn compute_bridge_plan(
    request: &NetworkRequest,
    topology: Option<&NetworkTopologyRecord>,
    snapshot: &NetworkSnapshot,
) -> CoreResult<NetworkPlan> {
    let mut subnet = request.subnet.clone();
    if subnet.is_empty() {
        let mut chosen = None;
        for second in (16u8..=31).rev() {
            let cand = format!("172.{second}.240.0/24");
            if !prefix_conflicts(&cand, topology, &snapshot.prefixes)? {
                chosen = Some(cand);
                break;
            }
        }
        if chosen.is_none() {
            for third in 240u8..=255 {
                let cand = format!("192.168.{third}.0/24");
                if !prefix_conflicts(&cand, topology, &snapshot.prefixes)? {
                    chosen = Some(cand);
                    break;
                }
            }
        }
        subnet = chosen.ok_or_else(|| {
            CoreError::invalid(
                "SW_NETWORK_SUBNET",
                "no preferred private /24 subnet is free",
            )
        })?;
    } else if prefix_conflicts(&subnet, topology, &snapshot.prefixes)? {
        return Err(CoreError::invalid(
            "SW_NETWORK_CONFLICT",
            "selected subnet overlaps an existing host, Docker, or VPN prefix",
        ));
    }
    let limit = if snapshot.mtu_limit == 0 {
        1500
    } else {
        snapshot.mtu_limit
    };
    if !(576..=65535).contains(&limit) {
        return Err(CoreError::invalid(
            "SW_NETWORK_MTU",
            "observed host MTU limit is out of range",
        ));
    }
    let mtu = if request.mtu == 0 {
        1400.min(limit)
    } else if request.mtu > limit {
        return Err(CoreError::invalid(
            "SW_NETWORK_MTU",
            "requested MTU exceeds observed uplink limit",
        ));
    } else {
        request.mtu
    };
    let (base, bits) = parse_ipv4_cidr(&subnet)?;
    if bits != 24 {
        return Err(CoreError::invalid(
            "SW_NETWORK_SUBNET",
            "managed bridge subnet must be a /24 prefix",
        ));
    }
    let o = base.octets();
    let gateway = Ipv4Addr::new(o[0], o[1], o[2], 1).to_string();
    Ok(NetworkPlan {
        subnet,
        gateway,
        mtu,
        host_boot_id: snapshot.host_boot_id.clone(),
    })
}

/// Parses `ip -json -details link show` output into [`NetworkLink`] records.
pub(crate) fn parse_links_json(raw: &[u8]) -> CoreResult<Vec<NetworkLink>> {
    let items: Vec<Value> = serde_json::from_slice(raw)?;
    let mut links = Vec::with_capacity(items.len());
    for item in items {
        let index = item
            .get("ifindex")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| CoreError::invalid("SW_NETWORK_PARSE", "missing link ifindex"))?;
        let name = item
            .get("ifname")
            .and_then(Value::as_str)
            .ok_or_else(|| CoreError::invalid("SW_NETWORK_PARSE", "missing link ifname"))?
            .to_owned();
        let flags = item.get("flags").and_then(Value::as_array);
        let has_flag =
            |flag: &str| flags.is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(flag)));
        links.push(NetworkLink {
            name,
            index,
            alias: item
                .get("ifalias")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            mac: item
                .get("address")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            mtu: item
                .get("mtu")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0),
            master: item
                .get("master")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            kind: item
                .get("linkinfo")
                .and_then(|li| li.get("info_kind"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            up: has_flag("UP"),
            carrier: has_flag("LOWER_UP"),
            addresses: Vec::new(),
        });
    }
    Ok(links)
}

fn parse_ipv4_cidr(cidr: &str) -> CoreResult<(Ipv4Addr, u8)> {
    let (addr_s, bits_s) = cidr
        .split_once('/')
        .ok_or_else(|| CoreError::invalid("SW_NETWORK_CIDR", format!("invalid CIDR: {cidr}")))?;
    let addr: Ipv4Addr = addr_s
        .parse()
        .map_err(|_| CoreError::invalid("SW_NETWORK_CIDR", format!("invalid IPv4: {addr_s}")))?;
    let bits: u8 = bits_s
        .parse()
        .map_err(|_| CoreError::invalid("SW_NETWORK_CIDR", format!("invalid prefix: {bits_s}")))?;
    if bits > 32 {
        return Err(CoreError::invalid(
            "SW_NETWORK_CIDR",
            format!("prefix length out of range: {bits}"),
        ));
    }
    Ok((addr, bits))
}

fn prefixes_overlap(a: &str, b: &str) -> CoreResult<bool> {
    let (a_ip, a_bits) = parse_ipv4_cidr(a)?;
    let (b_ip, b_bits) = parse_ipv4_cidr(b)?;
    let min_bits = a_bits.min(b_bits);
    if min_bits == 0 {
        return Ok(true);
    }
    let mask = u32::MAX << (32 - min_bits);
    Ok((u32::from(a_ip) & mask) == (u32::from(b_ip) & mask))
}

fn prefix_conflicts(
    candidate: &str,
    topology: Option<&NetworkTopologyRecord>,
    blockers: &[NetworkBlocker],
) -> CoreResult<bool> {
    for blocker in blockers {
        let (_, bits) = parse_ipv4_cidr(&blocker.prefix)?;
        if blocker.source == "route" && bits <= 1 {
            continue;
        }
        if topology.is_some() && blocker.interface == NETWORK_BRIDGE {
            continue;
        }
        if prefixes_overlap(candidate, &blocker.prefix)? {
            return Ok(true);
        }
    }
    Ok(false)
}
