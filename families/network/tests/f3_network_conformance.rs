//! Track F3 conformance tests for all five built-in network path kinds
//! (`routed`, `ssh-forward`, `tailscale-guest`, `host-routes`, `host-gateway`).

use sw_bundle::network_role::{OwnedResource, ServiceTarget};
use sw_conformance::network::{RecordingGuestRunner, run_network_conformance};
use sw_family_network::{
    HostGatewayKind, HostRoutesKind, RoutedKind, SshForwardKind, TailscaleGuestKind, WireGuardKind,
};

fn tcp_services() -> Vec<ServiceTarget> {
    vec![
        ServiceTarget {
            service: "gitlab".into(),
            host: "gitlab.internal".into(),
            port: 443,
            protocol: "https".into(),
            dns: "private".into(),
        },
        ServiceTarget {
            service: "gitlab".into(),
            host: "gitlab.internal".into(),
            port: 22,
            protocol: "ssh".into(),
            dns: "private".into(),
        },
        ServiceTarget {
            service: "proget".into(),
            host: "proget.internal".into(),
            port: 443,
            protocol: "https".into(),
            dns: "private".into(),
        },
    ]
}

#[tokio::test]
async fn all_five_network_kinds_pass_f2_conformance() {
    let runner = RecordingGuestRunner::succeeding();
    let services = tcp_services();

    let routed = RoutedKind::new("net-routed-1");
    let r = run_network_conformance(&routed, "res_g1", &services, &runner, None).await;
    assert!(r.passed(), "routed failed: {:?}", r.failed_lines());

    let seeded = vec![OwnedResource {
        id: "fwd:att_other:existing".into(),
        kind: "forward".into(),
        owner_attempt: "att_other".into(),
        detail: Some("pre-existing".into()),
    }];
    let ssh = SshForwardKind::with_seeded("net-ssh-1", seeded.clone());
    let r = run_network_conformance(&ssh, "res_g1", &services, &runner, Some("att_other")).await;
    assert!(r.passed(), "ssh-forward failed: {:?}", r.failed_lines());

    let ts = TailscaleGuestKind::with_seeded("net-ts-1", seeded.clone());
    let r = run_network_conformance(&ts, "res_g1", &services, &runner, Some("att_other")).await;
    assert!(r.passed(), "tailscale-guest failed: {:?}", r.failed_lines());

    let wg = WireGuardKind::with_seeded("net-wg-1", seeded);
    let r = run_network_conformance(&wg, "res_g1", &services, &runner, Some("att_other")).await;
    assert!(r.passed(), "wireguard failed: {:?}", r.failed_lines());

    let host_routes = HostRoutesKind::new("net-host-routes-1");
    let r = run_network_conformance(&host_routes, "res_g1", &services, &runner, None).await;
    assert!(r.passed(), "host-routes failed: {:?}", r.failed_lines());

    let host_gw = HostGatewayKind::new("net-host-gateway-1");
    let r = run_network_conformance(&host_gw, "res_g1", &services, &runner, None).await;
    assert!(r.passed(), "host-gateway failed: {:?}", r.failed_lines());
}
