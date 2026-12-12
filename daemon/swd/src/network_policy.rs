//! Single-grant requests for administrator review. These describe a desired path, not
//! a diagnosis of a missing rule. They are never a replacement tailnet policy.
//!
//! The caller supplies both nodes from one local status snapshot. Reviewers must
//! still check ownership of the addresses, the listener and existing permissions
//! in the target tailnet before adding anything to its grants array.

use std::collections::BTreeSet;
use std::net::IpAddr;

use serde_json::{Value, json};
use sw_federation::localapi::Node;

/// Only node addresses, never arbitrary hostnames, routes, tags or Quad100.
/// See https://tailscale.com/docs/reference/reserved-ip-addresses.
fn device_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            matches!(v4.octets(), [100, 64..=127, _, _])
                && !matches!(
                    v4.octets(),
                    [100, 100, 0 | 100, _] | [100, 115, 92 | 93, _] | [100, 101, 102, 103]
                )
        }
        IpAddr::V6(v6) => {
            matches!(v6.segments(), [0xfd7a, 0x115c, 0xa1e0, ..])
                && !matches!(
                    v6.segments(),
                    [_, _, _, 0, 0, 0, 0, 0x53] | [_, _, _, 0xab12, 0x4843, 0xcd96, 0x6264, 0x6400]
                )
        }
    }
}

fn selectors(node: &Node) -> Option<BTreeSet<IpAddr>> {
    if node.id.is_empty()
        || !node
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return None;
    }
    let ips: BTreeSet<_> = node.tailscale_ips.as_ref()?.iter().copied().collect();
    if ips.is_empty() || !ips.iter().copied().all(device_address) {
        return None;
    }
    Some(ips)
}

fn endpoints(from: &Node, to: &Node) -> Option<Value> {
    let src = selectors(from)?;
    let dst = selectors(to)?;
    if from.id == to.id || !src.is_disjoint(&dst) {
        return None;
    }
    Some(json!({"src":src, "dst":dst}))
}

/// Generate the one-way TCP request only. Reverse enrolment, relay capability,
/// screen media and control are separate decisions.
pub(crate) fn peer_request(local: &Node, peer: &Node, fleet_port: u16) -> Option<Value> {
    if fleet_port == 0 {
        return None;
    }
    let mut grant = endpoints(local, peer)?;
    grant["ip"] = json!([format!("tcp:{fleet_port}")]);
    Some(json!({
        "kind": "tailscale_peer",
        "review_only": true,
        "source_node_id": local.id,
        "destination_node_id": peer.id,
        "grant": grant,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tailscale_client::TailscaleClient;

    fn node(id: &str, ips: &[&str]) -> Node {
        serde_json::from_value(json!({
            "ID": id, "TailscaleIPs": ips, "HostName": "*", "Tags": ["tag:private"],
            "Relay": "lhr", "CurAddr": "192.0.2.1:41641",
        }))
        .expect("fixture node")
    }

    #[test]
    fn review_only_one_direction_one_listener_without_unrelated_node_data() {
        let local = node("nLocal", &["fd7a:115c:a1e0::2", "100.72.0.2", "100.72.0.2"]);
        let peer = node("nPeer", &["100.64.0.7"]);
        assert_eq!(
            peer_request(&local, &peer, 9443),
            Some(json!({
                "kind": "tailscale_peer",
                "review_only": true,
                "source_node_id": "nLocal",
                "destination_node_id": "nPeer",
                "grant": {
                    "src": ["100.72.0.2", "fd7a:115c:a1e0::2"],
                    "dst": ["100.64.0.7"],
                    "ip": ["tcp:9443"],
                }
            }))
        );
    }

    #[test]
    fn ambiguous_or_non_device_selectors_produce_no_request() {
        let local = node("nLocal", &["100.66.0.1"]);
        let peer = node("nPeer", &["100.66.0.2"]);
        assert!(peer_request(&local, &peer, 0).is_none());
        for invalid in [
            node("", &["100.66.0.3"]),
            node("*", &["100.66.0.3"]),
            node("nLocal", &["100.66.0.3"]),
            node("nOther", &["100.66.0.1"]),
            node("nOther", &[]),
        ] {
            assert!(peer_request(&local, &invalid, 7443).is_none());
        }
        for address in [
            "100.63.255.255",
            "100.128.0.0",
            "100.100.100.100",
            "100.100.0.8",
            "100.115.93.7",
            "100.101.102.103",
            "10.0.0.1",
            "::ffff:100.66.0.3",
            "fd7a:115c:a1e0::53",
            "fd7a:115c:a1e0:ab12:4843:cd96:6264:6400",
        ] {
            let invalid = node("nOther", &["100.67.0.1", address]);
            assert!(peer_request(&local, &invalid, 7443).is_none(), "{address}");
            assert!(peer_request(&invalid, &peer, 7443).is_none(), "{address}");
        }
    }

    #[test]
    fn relay_candidate_selectors_support_a_separate_app_only_grant() {
        let fixed = node("nFixed", &["100.66.0.1"]);
        let relay = node("nRelay", &["100.66.0.2"]);
        let mut grant = endpoints(&fixed, &relay).expect("two distinct devices");
        grant["app"] = json!({"tailscale.com/cap/relay":[]});
        assert_eq!(
            grant,
            json!({
                "src":["100.66.0.1"], "dst":["100.66.0.2"], "app":{"tailscale.com/cap/relay":[]}
            })
        );
    }

    // Phase 0 feasibility check. The gateway's read-only API client cannot
    // preserve policy comments or distinguish two revisions of the same JSON.
    // Keep requests standalone until a lossless, conditional writer exists.
    #[tokio::test]
    async fn gateway_json_is_not_a_source_for_conditional_policy_edits() {
        use axum::{Router, http::header, routing::get};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("local address");
        let plain = r#"{"grants":[],"tests":[],"other":{"keep":true}}"#;
        let commented = r#"{ // team policy
            "grants": [], "tests": [], "other":{"keep":true},
        }"#;
        let mut mock = Router::new();
        for (revision, body) in [("one", plain), ("two", plain), ("three", commented)] {
            mock = mock.route(
                &format!("/{revision}/api/v2/tailnet/-/acl"),
                get(move || async move { ([(header::ETAG, format!("\"{revision}\""))], body) }),
            );
        }
        let server = tokio::spawn(async move { axum::serve(listener, mock).await });
        let client = |rev: &str| TailscaleClient::new(format!("http://{address}/{rev}"));
        let first = client("one")
            .get_acl_policy("fixture")
            .await
            .expect("first");
        let second = client("two")
            .get_acl_policy("fixture")
            .await
            .expect("second");
        assert_eq!(first, second);
        assert!(client("three").get_acl_policy("fixture").await.is_err());
        server.abort();
    }
}
