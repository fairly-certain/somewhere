//! The next action of `swd`'s own reasons, and every list the composition root adds to
//! the daemon's (sw_kernel::next).

use sw_kernel::next::{Hint, hint};

/// `swd`'s own reasons: why it stops or refuses to start, and its configuration's.
pub const HINTS: &[Hint] = &[
    hint(
        "SW_DAEMON_FLAGS",
        "Run sw daemon install, which starts swd with the flags it needs.",
    ),
    hint(
        "SW_DAEMON_CONFIG",
        "Check the artifact server's IPv4 address, network prefix and absolute root path before running artifacts.serve.v1 again.",
    ),
    hint(
        "SW_DAEMON_SOCKET",
        "Another swd may hold the socket: sw daemon status shows which one runs.",
    ),
    hint(
        "SW_DAEMON_ACTIVATION",
        "Install the service again with sw daemon install, which writes the activation swd expects.",
    ),
    hint(
        "SW_DAEMON_LOG",
        "sw daemon status names the log swd writes and whether it can be written.",
    ),
    hint(
        "SW_DAEMON_FAILED",
        "sw daemon status names the log that holds the failure; retry the same call with the same key once it runs.",
    ),
    hint(
        "SW_CONFIG_KEY_UNKNOWN",
        "Remove or rename the key the message names in config.toml, and check it with sw config validate.",
    ),
    hint(
        "SW_CONFIG_KIND_TWICE",
        "Read the modules View for the provider bundle that names a kind this build compiles in, and remove that bundle's directory from the bundles directory beside config.toml.",
    ),
    hint(
        "SW_CONFIG_KIND_UNKNOWN",
        "Read the providers View for the instances this build runs; sw config validate names the kinds it knows.",
    ),
    hint(
        "SW_MIRROR_REFRESH_FAILED",
        "Read the mirrors View for each repository's Git error, then run gitlab.mirror.refresh.v1 again once GitLab answers over SSH from this host.",
    ),
    hint(
        "SW_MIRROR_UNAVAILABLE",
        "Install the daemon again with sw daemon install and check the host mirror configuration.",
    ),
    hint(
        "SW_CONFIG_VALIDATION_FAILED",
        "Fix config.toml as the message says and check it with sw config validate before swd starts again.",
    ),
    hint(
        "SW_CONFIG_AMBIGUOUS_PROJECT_MANIFEST",
        "Keep a single somewhere.toml manifest in the project root, then run work.plan.v1 again.",
    ),
    hint(
        "SW_CONTEXT_BOUNDARY_VIOLATION",
        "Read the contexts View, or add the destination, VPN profile, or provider instance to this context in config.toml and check it with sw config validate.",
    ),
    hint(
        "SW_APPLE_PROXY_UNINSTALL_FAILED",
        "Inspect the launchd error in the message, then retry machine.proxy.uninstall.v1.",
    ),
    hint(
        "SW_WEB_PROXY_FAILED",
        "Read the message, then run machine.proxy.status.v1 again; sw readiness daemon shows the web-proxy step.",
    ),
    hint(
        "SW_ARTIFACT_FETCH_FAILED",
        "Check network access to the upstream download URLs, then run artifacts.fetch.v1 again.",
    ),
    hint(
        "SW_ARTIFACT_SERVE_FAILED",
        "Inspect the systemd unit status and retry artifacts.serve.v1.",
    ),
    hint(
        "SW_ARTIFACT_SERVE_UNSUPPORTED",
        "Read the providers View; artifacts.serve.v1 runs only on a Linux Firecracker host.",
    ),
    hint(
        "SW_BACKEND_UNSUPPORTED",
        "Read the providers View for the backends available on this host.",
    ),
    hint(
        "SW_BASE_FAILED",
        "Inspect the message and check base state with machine.base.status.v1, then retry the same call with the same key.",
    ),
    hint(
        "SW_BASE_UNSUPPORTED",
        "Read the providers View; machine.base.status.v1 and base selection require a Linux Firecracker host.",
    ),
    hint(
        "SW_FORWARD_FAILED",
        "Check that the target machine is running in the machines View, then call machine.forward.v1 again.",
    ),
    hint(
        "SW_GATEWAY_DOWN",
        "Check reachability with gateway.status.v1 and start the host tunnel with gateway.start.v1.",
    ),
    hint(
        "SW_GATEWAY_START_FAILED",
        "Check SSH access to the configured mac_ssh_target and gateway.status.v1, then retry gateway.start.v1.",
    ),
    hint(
        "SW_GATEWAY_STOP_FAILED",
        "Check the tunnel state with gateway.status.v1, then retry gateway.stop.v1.",
    ),
    hint(
        "SW_GATEWAY_TARGET_REQUIRED",
        "Set the mac_ssh_target in config.toml, verify with sw config validate, and retry gateway.start.v1.",
    ),
    hint(
        "SW_HOST_SETUP_FAILED",
        "Check host readiness with host.setup.check.v1 and retry host.setup.apply.v1 after fixing the error.",
    ),
    hint(
        "SW_HOST_SETUP_UNSUPPORTED",
        "Read the providers View; host.setup.check.v1 and host.setup.apply.v1 run only on Linux hosts.",
    ),
    hint(
        "SW_MACHINE_MEMORY_CAP_FAILED",
        "Check the machine state in the machines View and retry machine.resize.v1.",
    ),
    hint(
        "SW_MACHINE_RESERVED",
        "Choose a different machine name or check active machines in the machines View.",
    ),
    hint(
        "SW_MIRROR_SERVE_FAILED",
        "Inspect the systemd unit status and retry mirror.serve.v1.",
    ),
    hint(
        "SW_MIRROR_SERVE_UNSUPPORTED",
        "Read the providers View; mirror.serve.v1 runs only on a Linux Firecracker host.",
    ),
    hint(
        "SW_TERMINAL_INVALID_INPUT",
        "Send valid JSON input frames to the live machine.exec.v1 terminal stream.",
    ),
    hint(
        "SW_TERMINAL_NOT_FOUND",
        "Check the Operation state in the operation View or start a new session with machine.exec.v1.",
    ),
    hint(
        "SW_TERMINAL_WRITE_FAILED",
        "Check whether the session has exited in the operation View, or start a new session with machine.exec.v1.",
    ),
    hint(
        "SW_UPDATES_FAILED",
        "Check sw daemon logs or the service journal for the first failure of the named update component.",
    ),
    hint(
        "SW_UPDATES_MANIFEST_UNREADABLE",
        "Read the updates View for the manifest's error, fix updates.manifest_url in config.toml and check it with sw config validate, then run updates.check.v1 again.",
    ),
    hint(
        "SW_UPDATES_CHANNEL_MISMATCH",
        "Set updates.channel in config.toml to the manifest's channel, or point updates.manifest_url at this channel's manifest, then run updates.check.v1 again.",
    ),
    hint(
        "SW_UPDATES_STATE_UNREADABLE",
        "Read the updates View for the file that does not read; the host updater rewrites it on its next run, then run updates.check.v1 again.",
    ),
    hint(
        "SW_UPDATES_CLIENT_UNKNOWN",
        "Read the updates View for the registered clients' IDs, then call updates.client.reload.v1 with one of them or without client_id.",
    ),
    hint(
        "SW_UPDATES_ARGUMENTS",
        "Read the registry View for the arguments of updates.client.register.v1 and updates.client.reload.v1, then call it again with them.",
    ),
    hint(
        "SW_RELEASE_QUARANTINED",
        "Read sw://views/updates for the quarantine:<version> reason, or clear it with release.quarantine.v1 before running fleet.converge.v1.",
    ),
    hint(
        "SW_CONVERGE_HALTED",
        "Read sw://views/updates and sw://views/notifications for the halted wave evidence, then fix or quarantine with release.quarantine.v1.",
    ),
    hint(
        "SW_CONVERGE_ARGUMENTS",
        "Read sw://views/registry?capability=fleet.converge.v1 for the arguments and example, then retry the same call with the same key.",
    ),
    hint(
        "SW_CONVERGE_DISABLED",
        "Set experimental_convergence under updates in config.toml, check it with sw config validate, and read sw://views/updates.",
    ),
    hint(
        "SW_HOST_TAILSCALE_DELEGATION_FORBIDDEN",
        "Read the daemon View; host Tailscale re-authentication requires a direct owner request without X-Sw-Delegation.",
    ),
    hint(
        "SW_HOST_UPGRADE_FAILED",
        "Read sw://views/updates for the host upgrade failure and retry host.upgrade.v1 or run updates.gc.v1 if space is low.",
    ),
    hint(
        "SW_CONVERGE_TARGET_UNKNOWN",
        "Read sw://views/peers for the enrolled peers' names, then call fleet.converge.v1 again naming only them or this host.",
    ),
    hint(
        "SW_CONVERGE_UNSUPPORTED",
        "Read sw://views/registry for the upgrade capabilities this daemon registers, then call fleet.converge.v1 without that target.",
    ),
    hint(
        "SW_CONVERGE_RELEASE_MISSING",
        "Read sw://views/updates for the staged release, stage target_version with host.upgrade.v1 and dry_run, then call fleet.converge.v1 again.",
    ),
    hint(
        "SW_CONVERGE_APPROVAL_REQUIRED",
        "Read the decisions View for the waiting step, answer it with kernel.operation.answer.v1, then call fleet.converge.v1 again.",
    ),
    hint(
        "SW_CONVERGE_DISPATCH_TIMEOUT",
        "Read sw://views/updates and sw://views/peers for the slow target, then retry the same call with the same key.",
    ),
    hint(
        "SW_CONVERGE_ROLLBACK_UNSUPPORTED",
        "Read sw://views/updates for the quarantined release and the halted wave, then roll the named target back on its own host.",
    ),
    hint(
        "SW_CONVERGE_PEER_NOT_LIVE",
        "Read sw://views/peers for the peer's build, enable updates.live_convergence on that peer, then call fleet.converge.v1 again.",
    ),
    hint(
        "SW_CONVERGE_STATE_UNWRITTEN",
        "Read sw://views/updates for the release, free space under ~/.local/state/somewhere/convergence, then call release.quarantine.v1 again.",
    ),
    hint(
        "SW_CONVERGE_LOCAL_CANARY_UNVERIFIED",
        "Read sw://views/peers for an enrolled peer to name as canary_host, or call host.upgrade.v1 for this host alone, then call fleet.converge.v1 again.",
    ),
    hint(
        "SW_CONVERGE_CANARY_UNVERIFIED",
        "Read sw://views/peers for the canary's release and sw://views/updates on the canary, then call fleet.converge.v1 again once it runs the release.",
    ),
    hint(
        "SW_CONVERGE_TARGET_UNSUPPORTED",
        "Read sw://views/machines for the target's owner and platform, then converge it from its owning host on a stable, beta or canary channel.",
    ),
    hint(
        "SW_HOST_UPGRADE_CHANNEL_MISMATCH",
        "Read sw://views/updates for the release's channel, then call host.upgrade.v1 with that channel or another release.",
    ),
    hint(
        "SW_HOST_UPGRADE_DIGEST_MISMATCH",
        "Read sw://views/updates for the release's manifest_digest, then call host.upgrade.v1 with that digest or quarantine it with release.quarantine.v1.",
    ),
    hint(
        "SW_HOST_UPGRADE_DEFERRED",
        "Read sw://views/updates for the pinned Operations, then retry the same call with the same key once they settle.",
    ),
    hint(
        "SW_BUNDLE_SYNC_FAILED",
        "Read sw://views/modules and sw://views/updates for the bundle sync failure, then retry bundle.sync.v1.",
    ),
    hint(
        "SW_DEVICE_AGENT_IO",
        "Check sw daemon status and the local plugged-in-agent seat socket, then retry the same call with the same key.",
    ),
    hint(
        "SW_DEVICE_AGENT_TIMEOUT",
        "Check sw daemon status and the local plugged-in-agent seat process, then retry the same call with the same key.",
    ),
    hint(
        "SW_DEVICE_AGENT_UID_MISMATCH",
        "Check sw daemon status and restart the local plugged-in-agent under the same user as swd.",
    ),
    hint(
        "SW_DEVICE_AGENT_UNAVAILABLE",
        "Check sw daemon status and start the local plugged-in-agent service, then retry the same call with the same key.",
    ),
    hint(
        "SW_DEVICE_AGENT_UNSAFE_SOCKET",
        "Fix seat.sock permissions to owner-only (0600) and check sw daemon status before retrying.",
    ),
    hint(
        "SW_DEVICE_DELEGATION_FORBIDDEN",
        "Read the daemon View; device-seat control requires a direct owner request without X-Sw-Delegation.",
    ),
    hint(
        "SW_DEVICE_GRANT_REQUIRED",
        "Read the peers View for the caller daemon ID and add an explicit grant in device_grants.json before retrying.",
    ),
    hint(
        "SW_DEVICE_PERMISSION_REQUIRED",
        "Grant local OS input/accessibility permission to plugged-in-agent, then check sw daemon status and retry.",
    ),
    hint(
        "SW_DEVICE_SEAT_ERROR",
        "Read the message and the peers View, then retry the same call with the same key.",
    ),
    hint(
        "SW_DEVICE_SEAT_PROTOCOL",
        "Update swd and plugged-in-agent to matching versions and check sw daemon status.",
    ),
    hint(
        "SW_DEVICE_SEAT_UNSUPPORTED",
        "Read the peers View to check the remote peer's build and update its swd to a version supporting device seats.",
    ),
    hint(
        "SW_DEVICE_STOP_FORBIDDEN",
        "Read the peers View; only the peer that started the active device-seat session or the local owner can stop it.",
    ),
    hint(
        "SW_DEVICE_SESSION_NOT_FOUND",
        "Read the peers View; the screen session ended or is not one this daemon views or hosts, so start a new screen session.",
    ),
    hint(
        "SW_SEAT_GRANT_REVOKED",
        "The host stopped the screen session because its seat grant was revoked or expired; ask the host's owner to grant access again (sw admin seat grant).",
    ),
    hint(
        "SW_DEVICE_SCREEN_STOP_PARTIAL",
        "Read the peers View and check sw daemon status, then retry stopping the screen session.",
    ),
    hint(
        "SW_DEVICE_SEAT_BUSY",
        "Read the peers View and stop the active device-seat session before starting another.",
    ),
    hint(
        "SW_DEVICE_SEAT_NO_CANDIDATES",
        "Read the peers View to check Tailscale connectivity between both daemons, then retry the same call with the same key.",
    ),
    hint(
        "SW_SEAT_GRANT_REQUIRED",
        "On the target host's local socket, grant the peer or pair the controller (sw admin seat grant, sw admin seat pair); sw daemon status shows the host's seat state.",
    ),
    hint(
        "SW_SEAT_LOCKDOWN_ACTIVE",
        "The host's seats are locked down; clear the lockdown on that host's local socket, then check sw daemon status.",
    ),
    hint(
        "SW_SEAT_CAPABILITY_DENIED",
        "Ask for view-only access, or widen the controller's seat grant on the host; sw daemon status shows the host's seat state.",
    ),
    hint(
        "SW_SEAT_REQUEST_REQUIRED",
        "Sign a SeatSessionRequest with the client device's own P-256 key and send it as seat_request, then retry the same call with the same key.",
    ),
    hint(
        "SW_SEAT_REQUEST_INVALID",
        "Sign a fresh SeatSessionRequest naming this daemon, its seat and the viewer's pins, then retry the same call with the same key.",
    ),
    hint(
        "SW_SEAT_REQUEST_SIGNATURE",
        "Sign the canonical message with the controller key the request names, then retry the same call with the same key.",
    ),
    hint(
        "SW_SEAT_REQUEST_EXPIRED",
        "Check both clocks, sign a fresh request valid for at most 60 seconds, then retry the same call with the same key.",
    ),
    hint(
        "SW_SEAT_REQUEST_REPLAYED",
        "Sign a fresh request with a new nonce, then retry the same call with the same key.",
    ),
    hint(
        "SW_SEAT_PAIR_TOKEN",
        "Pairing tokens redeem once and expire; ask the host's owner for a fresh pairing, and check sw daemon status on the host.",
    ),
    hint(
        "SW_SEAT_ACCESS_REQUEST_LIMIT",
        "Ask the host's owner to approve or dismiss the pending access requests, then retry the same call with the same key.",
    ),
    hint(
        "SW_SEAT_STORE",
        "Check sw daemon status and the permissions of swd.seat-grants.db in the daemon's state directory.",
    ),
    hint(
        "SW_DEVICE_SEAT_UNAVAILABLE",
        "Check sw daemon status and start the local plugged-in-agent service, then retry the same call with the same key.",
    ),
    hint(
        "SW_TAILSCALE_OPERATOR_REQUIRED",
        "Run sudo tailscale set --operator=$USER once on Linux (or sudo tailscale up --force-reauth), then check sw daemon status and retry.",
    ),
    hint(
        "SW_TAILSCALE_REAUTH_FAILED",
        "Check sw daemon status and tailscale status, or run sudo tailscale up --force-reauth in a terminal.",
    ),
    hint(
        "SW_TAILSCALE_UNAVAILABLE",
        "Start Tailscale on this host and check sw daemon status before retrying.",
    ),
    hint(
        "SW_PEER_AMBIGUOUS",
        "Read the peers View for each enrolled peer's unique daemon ID and pass that daemon ID instead of a shared display name.",
    ),
    hint(
        "SW_DEVICE_REVERSE_CONTROL_ACTIVE",
        "Read the peers View: that peer already controls this seat. Wait for its session to end, or share again with switch_direction set to take the seat over.",
    ),
    hint(
        "SW_PEER_HELLO_ONLY",
        "sw-hello/1 answers only GET /v1/peers/hello; send other peer calls over sw-peers/1 once the peers View shows the daemon enrolled.",
    ),
    hint(
        "SW_PEER_OWNER_GRANT_REQUIRED",
        "Read the peers View: this iroh peer has no tailnet login and no owner grant. The person enrols it over the tailnet with sw daemon enroll, then retry the same call with the same key.",
    ),
    hint(
        "SW_CLIENT_DEVICES_UNAVAILABLE",
        "Check sw daemon status and retry the same call with the same key once the client_devices View is ready.",
    ),
    hint(
        "SW_TUNNEL_QUOTA_EXCEEDED",
        "The peer already holds its most concurrent sw-peers/1 tunnel streams; retry the same call with the same key once one of them ends.",
    ),
    hint(
        "SW_BINDING_EXPIRED",
        "Read the bindings View and create a fresh binding with ingress.bind.v1.",
    ),
    hint(
        "SW_BINDING_TARGET_STOPPED",
        "Start the target machine with machine.start.v1 or read the bindings View, then call ingress.bind.v1.",
    ),
    hint(
        "SW_CONVERGE_CANARY_SOAK_FAILED",
        "Read sw://views/updates and sw://views/peers for the canary soak failure, quarantine with release.quarantine.v1 if needed, then retry fleet.converge.v1.",
    ),
    hint(
        "SW_CONVERGE_VIEW_UNREADABLE",
        "Read sw://views/peers and sw://views/updates to inspect daemon views, then retry fleet.converge.v1.",
    ),
    hint(
        "SW_CAPABILITY_REFUSED",
        "Read the registry View for the refused capability and check sw agent grant, then retry the same call with the same key.",
    ),
    hint(
        "SW_CONTEXT_FORBIDDEN",
        "Read the contexts View for permitted contexts and check sw agent grant before calling again.",
    ),
    hint(
        "SW_POLICY_DENIED",
        "Read the decisions View for the policy refusal and check sw agent grant before retrying.",
    ),
    hint(
        "SW_VPN_TRACE_TARGET_INVALID",
        "Enter a valid bare DNS hostname or URL for the VPN trace target and retry sw vpn verify.",
    ),
];

/// Every reason list the composition adds beside the kernel's and core's, which `Composer`
/// holds from the start; the VPN family's only when it is registered.
pub fn lists(vpn: bool) -> Vec<&'static [Hint]> {
    let mut lists = vec![
        HINTS,
        sw_transport::errors::HINTS,
        sw_compute::reason::HINTS,
        sw_compute::transfer::reason::HINTS,
        sw_family_machines::HINTS,
        sw_family_network::HINTS,
        sw_family_accounts::HINTS,
        sw_family_access::HINTS,
        sw_family_claims::HINTS,
        sw_family_ingress::HINTS,
        sw_family_pools::HINTS,
        sw_family_secrets::reason::HINTS,
        sw_family_work::HINTS,
        sw_family_workspace::HINTS,
        sw_family_compute::HINTS,
        sw_federation::HINTS,
        sw_extensions::HINTS,
    ];
    if vpn {
        lists.push(sw_family_vpn::HINTS);
    }
    lists
}
