//! The `describe` blocks of `host.upgrade.v1`, `bundle.sync.v1` and `fleet.converge.v1`.

use serde_json::json;
use sw_kernel::describe::{Describe, Prerequisite};

pub(super) fn describe_host_upgrade() -> Describe {
    Describe {
        summary: "Stage, verify, and apply a host release upgrade onto the target host.".into(),
        use_when: Some(
            "Never directly: invoked by fleet.converge.v1 or sw update; read sw://views/updates."
                .into(),
        ),
        avoid_when: Some("The release is quarantined in the updates View.".into()),
        prerequisites: vec![Prerequisite {
            name: "the updates View shows no quarantine for target_version".into(),
            detail: Some("Read sw://views/updates for release and quarantine status.".into()),
        }],
        example: Some(
            json!({"target_version": "v0.44.0", "host": "workstation-1", "dry_run": true}),
        ),
        arguments: sw_kernel::describe::arguments(&[
            ("target_version", "Target release version string."),
            ("host", "Target host name; defaults to the local host."),
            ("channel", "Release channel (stable, beta, canary, local)."),
            (
                "manifest_digest",
                "Optional sha256:<64-hex> manifest digest.",
            ),
            (
                "allow_quarantined",
                "Bypass quarantine refusal when explicitly confirmed.",
            ),
            ("dry_run", "Verify eligibility without mutating the host."),
        ]),
        cli: None,
    }
}

pub(super) fn describe_bundle_sync() -> Describe {
    Describe {
        summary: "Synchronize a capability bundle to the target version/digest across the host or peer.".into(),
        use_when: Some(
            "Never directly: invoked by fleet.converge.v1 Wave 2 for Plane-2 bundles; read sw://views/updates.".into(),
        ),
        avoid_when: Some("The target bundle is draining active operations.".into()),
        prerequisites: vec![Prerequisite {
            name: "the modules View or updates View names the bundle".into(),
            detail: Some("Read sw://views/updates or sw://views/modules first.".into()),
        }],
        example: Some(json!({"bundle": "sw-provider-hetzner", "version": "1.2.0", "dry_run": true})),
        arguments: sw_kernel::describe::arguments(&[
            ("bundle", "Bundle identifier to synchronize."),
            ("version", "Target bundle version."),
            ("digest", "Optional sha256:<64-hex> artifact digest."),
            ("target_host", "Target host or peer name."),
            ("trust", "Operator trust stance (trusted or untrusted)."),
            ("dry_run", "Verify without installing."),
        ]),
        cli: None,
    }
}

pub(super) fn describe_fleet_converge() -> Describe {
    Describe {
        summary: "Converge hosts, gateways, bundles, running sandboxes, and clients across 5 circuit-broken waves.".into(),
        use_when: Some(
            "Never directly: experimental fleet convergence is disabled in v0.1.0.".into(),
        ),
        avoid_when: Some("The target release is quarantined in sw://views/updates.".into()),
        prerequisites: vec![Prerequisite {
            name: "the peers and updates Views reflect enrolled fleet state".into(),
            detail: Some("Read sw://views/peers and sw://views/updates before converging.".into()),
        }],
        example: Some(json!({
            "target_version": "v0.44.0",
            "canary_host": "canary-1",
            "gateways": ["gw-1"],
            "hosts": ["host-1"],
            "sandboxes": ["sb-1", "sb-2"],
            "batch_size": 2,
            "defer_offline": true
        })),
        arguments: sw_kernel::describe::arguments(&[
            ("target_version", "Target release version for the fleet."),
            ("channel", "Release channel (stable, beta, canary, local)."),
            ("manifest_digest", "Optional sha256:<64-hex> manifest digest."),
            ("canary_host", "Wave 0 canary host: an enrolled peer. This host is refused as canary when later waves follow, as its release activates only after the run."),
            ("canary_soak_secs", "Wave 0 canary soak window in seconds (0..=600) before later waves proceed."),
            ("gateways", "Wave 1 cloud VPN gateways."),
            ("hosts", "Wave 2 remaining hosts."),
            ("bundles", "Wave 2 OCI bundles to sync."),
            ("sandboxes", "Wave 3 running sandboxes upgraded in batches."),
            ("batch_size", "Sandboxes per Wave 3 batch (default 2)."),
            ("include_sleeping", "Wake, upgrade, verify, and re-sleep stopped sandboxes during Wave 3 (default false)."),
            ("max_concurrent", "Max concurrent sleeping sandboxes woken during Wave 3 (default 1, >= 1, capped at 16)."),
            ("security_mandatory", "Force sleeping sandbox sweep even when include_sleeping is false (default false; also triggered by release manifest metadata)."),
            ("defer_offline", "Defer unreachable targets for wake-on-reconnect instead of halting."),
            ("allow_quarantined", "Bypass quarantine refusal when explicitly confirmed."),
            ("max_retries", "Max full-jitter retries for transient target errors (default 1)."),
        ]),
        cli: None,
    }
}
