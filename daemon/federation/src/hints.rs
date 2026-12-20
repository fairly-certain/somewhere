//! The next action each of the federation's reasons names when the site that raised it named
//! none (sw_kernel::next).

use sw_kernel::next::{Hint, hint};

/// The federation's hints, which the composition root adds to the daemon's.
pub const HINTS: &[Hint] = &[
    hint(
        "SW_ENROLL_ARGUMENTS",
        "Read sw://views/registry?capability=kernel.daemon.enroll.v1 for the arguments and an example; the peers View names the daemons by ID.",
    ),
    hint(
        "SW_ENROLL_CLAIM",
        "Read the peers View for the daemons enrolled here; enrol another daemon with sw daemon enroll.",
    ),
    hint(
        "SW_ENROLL_EPOCH",
        "Read the peers View: the daemon's store is older than the one enrolled, so the person revokes it with sw daemon revoke and enrols it again.",
    ),
    hint(
        "SW_ENROLL_NOT_NEW",
        "Read the peers View for the identity it holds; give the machine a new daemon ID, then sw daemon enroll.",
    ),
    hint(
        "SW_IDENTITY_DUPLICATE",
        "Read the peers View for the quarantined claim; the person enrols the clone with a new identity through sw daemon enroll.",
    ),
    hint(
        "SW_PEER_ADDRESS",
        "Name the peer by its tailnet name or address, as the peers View shows it, in sw daemon enroll.",
    ),
    hint(
        "SW_PEER_HELLO",
        "Check that the peer's swd runs with --tailnet; sw readiness daemon shows the step, then retry the same call with the same key.",
    ),
    hint(
        "SW_PEER_HELLO_TIMEOUT",
        "Retry the same call with the same key: a first HTTPS answer waits for the tailnet certificate. The peers View shows the peer once it answers.",
    ),
    hint(
        "SW_PEER_IDENTITY",
        "Reach the daemon over the tailnet, where Tailscale names the caller; sw readiness daemon shows whether this host joined.",
    ),
    hint(
        "SW_PEER_REVOKED",
        "Read the peers View: the person enrols the daemon again with sw daemon enroll if it should return.",
    ),
    hint(
        "SW_PEER_UNKNOWN",
        "Read the peers View for the daemons enrolled here.",
    ),
    hint(
        "SW_REVOKE_DONE",
        "Read the peers View: the daemon was already revoked or never enrolled here.",
    ),
    hint(
        "SW_REVOKE_SELF",
        "Run sw daemon revoke on each daemon that enrolled this one.",
    ),
    hint(
        "SW_TAILNET_HOST_UNAVAILABLE",
        "The person starts Tailscale and logs it in, then enrols again with sw daemon enroll; sw readiness daemon shows the step.",
    ),
    hint(
        "SW_TAILNET_NOT_JOINED",
        "The person starts swd with --tailnet once the host's tailscaled is logged in; sw readiness daemon shows the step.",
    ),
    hint(
        "SW_PEER_ROLE",
        "Read the peers View for the roles approved here; the person enrols the caller again with sw daemon enroll --role catalogue.",
    ),
    hint(
        "SW_PEER_UNREACHABLE",
        "Read the daemon View for when the owner was last seen and whether it answers; sw daemon peers lists it, and its rows stay in the machines View.",
    ),
    hint(
        "SW_OUTPUT_RELAY",
        "Read the machines View for the daemon that owns the machine; sw logs reads its output again once that daemon answers.",
    ),
    hint(
        "SW_REPLICA_RESNAPSHOT",
        "Take a new snapshot from offset 0 and follow the entries after it; the daemon View shows when the authority was last seen.",
    ),
    hint(
        "SW_REPLICA_SNAPSHOT",
        "Take a new snapshot from offset 0; the daemon View shows whether the authority answers.",
    ),
    hint(
        "SW_REPLICA_GENERATION",
        "Check sw admin daemon status and swd.log on both hosts: update both daemons first; only revoke and re-enrol if the peer's store was intentionally restored from a backup.",
    ),
    hint(
        "SW_REPLICA_ORIGIN",
        "Read the peers View for the address each daemon is enrolled at; sw daemon enroll binds it again.",
    ),
    hint(
        "SW_REPLICA_REFLECTED",
        "Read the peers View: a peer sent this daemon's own entries back, so check its enrolment with sw daemon peers.",
    ),
    hint(
        "SW_REPLICA_ENTRY",
        "Read the daemon View for both daemons' builds; sw daemon install gives them one build, and the next exchange reads again.",
    ),
    hint(
        "SW_PROXY_MISSING",
        "Retry the same call with the same key at the daemon on your own host; it carries the Intent to the owner under a proxy.",
    ),
    hint(
        "SW_PROXY_RUN_GRANT",
        "The person the run acts for grants it one with sw agent grant; then retry the same call with the same key.",
    ),
    hint(
        "SW_PROXY_RUN_CEILING",
        "Nothing was carried. Ask the person the run acts for to do it, or to grant a wider ceiling with sw agent grant.",
    ),
    hint(
        "SW_RELAY_OWNER_UNAVAILABLE",
        "Retry the same call with the same key once the daemon View shows the owner reachable; the owner reads the same key as the same Operation.",
    ),
    hint(
        "SW_RELAY_CHAINED",
        "Send the Intent to the socket of the daemon the machines View names as the machine's owner.",
    ),
    hint(
        "SW_CHILD_REMOTE_FAILED",
        "Read sw://views/operation?operation=<op_ID> for the child's result at its authority, then send the composite again with a new key.",
    ),
    hint(
        "SW_BLOB_DIGEST_INVALID",
        "Read the updates View for the canonical sha256:<64-hex> digest and request /v1/peers/blobs/{digest} with it.",
    ),
    hint(
        "SW_BLOB_TOO_LARGE",
        "Read the updates View for the release artifact size; only blobs up to 256 MiB are relayed via /v1/peers/blobs/{digest}.",
    ),
    hint(
        "SW_BLOB_DIGEST_MISMATCH",
        "Run updates.check.v1 and retry fetching the blob from another enrolled peer or upstream mirror.",
    ),
    hint(
        "SW_BLOB_UNKNOWN",
        "Read the peers View for an enrolled peer holding the release, then retry updates.check.v1.",
    ),
    hint(
        "SW_BLOB_UNAVAILABLE",
        "Read the peers View for reachable enrolled peers and retry the same call with the same key.",
    ),
    hint(
        "SW_PEER_PREVIEW_UNSUPPORTED",
        "Read the daemon View for the peer's build, install a current build on that host with sw daemon install, then call machine.url.v1 again.",
    ),
    hint(
        "SW_PREVIEW_UNSUPPORTED",
        "Read the machines View for the daemon that owns the machine, then call machine.url.v1 against that owner.",
    ),
    hint(
        "SW_TUNNEL_UPGRADE_REQUIRED",
        "Call machine.url.v1 to open a local preview tunnel, or send Connection: Upgrade and Upgrade: sw-tcp to /v1/peers/tunnel.",
    ),
    hint(
        "SW_INGRESS_HOP_LIMIT",
        "Read the endpoints View for the machine's owning authority and open the peer tunnel directly against that authority.",
    ),
    hint(
        "SW_CLIENT_DEVICE_STORE",
        "Check sw daemon status and the permissions of swd.client-devices.db beside swd.db, then retry the same call with the same key.",
    ),
    hint(
        "SW_UNSUPPORTED",
        "Read the peers View for the peer's build and restart the screen session instead of replacing its transport.",
    ),
];
