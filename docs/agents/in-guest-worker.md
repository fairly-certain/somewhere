# Broker-backed in-guest worker attachment

Run a coding worker (such as a T3 Code server or an ACP worker) inside a Firecracker VM at native
guest disk speed without exposing guest network ports or copying long-lived host credentials into
the VM.

## Architecture

Two dedicated `sw-guestd` forwarders split ingress and egress across Firecracker `vsock` so
nothing crosses guest TCP networking and no host secret lives on guest disk:

```mermaid
flowchart LR
    HostUI["Host UI / Orchestrator (T3 Code / ACP client)"]
    HostBroker["Host swd + sw-broker (access.grant.v1)"]
    VsockIn["Firecracker vsock (host -> guest port)"]
    VsockOut["Firecracker vsock (guest -> host port 7700)"]
    Expose["sw-guestd --expose-local VSOCK_PORT:LOCAL_PORT"]
    BrokerFwd["sw-guestd --forward-broker vsock:7700"]
    Worker["In-guest worker (127.0.0.1:LOCAL_PORT)"]
    Ext4["Guest ext4 checkout (~/stack)"]

    HostUI --> VsockIn --> Expose -->|"127.0.0.1:LOCAL_PORT only"| Worker
    Worker -->|"native local syscalls"| Ext4
    Worker -->|"http://127.0.0.1:7700/<dest>/<path>"| BrokerFwd --> VsockOut --> HostBroker
```

- **Host-to-guest ingress (`--expose-local <vsock_port>:<local_port>`):** Listens on guest
  `AF_VSOCK` port `<vsock_port>`, admits only `VMADDR_CID_HOST` (CID 2), enforces a hard cap of
  64 concurrent streams, disables core dumps, and splices each accepted stream strictly to
  `127.0.0.1:<local_port>`. Remote host overrides and port `0` are refused at startup.
- **Guest-to-host egress (`--forward-broker vsock:7700`):** Listens on `127.0.0.1:7700` inside the
  guest and forwards requests to the host `sw-broker` channel (`v.sock_7700`), where `swd`
  injects the person's credential only for destinations explicitly granted via `access.grant.v1`.
  See [broker channels](../runtime/execution/broker-channels.md) for the host relay lifecycle.

## Prerequisites

1. A running Firecracker machine with `sw-guestd` installed (check with
   `sw mcp read machines`).
2. Broker destinations configured in `access.yaml` beside `~/.config/somewhere/config.toml` (check existing grants with
   `sw mcp read access`).
3. An in-guest worker binary installed in the guest account and configured to bind **only** to
   `127.0.0.1:<local_port>` (for example `127.0.0.1:3773`).

## Procedure

### 1. Grant scoped broker access on the host

Grant the machine only the destinations, HTTP methods, and path prefixes the in-guest worker needs
(for example a code host API or a configured model provider). The secret stays on the host:

```sh
sw mcp call access.grant.v1 \
  '{"destination":"gitlab","machine":"firecracker/<machine>","methods":["GET","POST"],"paths":["/api/v4/"]}' \
  --key grant-<machine>-gitlab
```

Verify the grant appears in the access View:

```sh
sw mcp read access
```

### 2. Start the broker forwarder in the guest

Ensure the guest egress forwarder is running so guest tools and the worker reach
`http://127.0.0.1:7700/<destination>/<path>`:

```sh
sw-guestd --forward-broker vsock:7700
```

`--forward-broker` is a dedicated single-purpose mode; run it as its own unit or background process
beside the guest control agent (`vsock:1024`) and `--expose-local`.

### 3. Start the in-guest worker on loopback

Start the coding worker as the non-root guest user bound strictly to `127.0.0.1:<local_port>` (for
example `3773`), with no `0.0.0.0` listener and no copied host token files:

```sh
# Example: bind the worker strictly to loopback inside the guest
<worker-command> --host 127.0.0.1 --port 3773
```

### 4. Expose the loopback port over host-only vsock

Start a dedicated reverse loopback forwarder process inside the guest mapping a guest vsock port
(for example `7710`) to the worker's loopback port (`3773`):

```sh
sw-guestd --expose-local 7710:3773
```

Choose a distinct guest vsock port (do not reuse `1024`, which belongs to the guest control agent,
or `7700`, which is the host broker relay port). The host attaches to the VM's Firecracker vsock
socket and connects to guest port `7710` (`CONNECT 7710\n`), reaching `127.0.0.1:3773` inside the
VM with zero exposed guest network interfaces.

### 5. Local host testing without a VM

To exercise the reverse forwarder on a Linux host without Firecracker or vsock, use local test
mode with an absolute private Unix socket path (`0600`, same-UID peers only):

```sh
sw-guestd --expose-local-unix /tmp/sw-worker.sock:3773
```

## Verification

1. **Ingress isolation:** Confirm the worker listens only on `127.0.0.1:<local_port>` inside the
   guest (`ss -tlnp`) and that host connections through vsock port `<vsock_port>` reach it cleanly.
2. **Broker egress:** From inside the guest, verify a granted broker route answers through
   `http://127.0.0.1:7700/<destination>/<path>` and that `sw mcp read access` increments the
   grant's request counter without any secret stored on guest disk.
3. **Clean shutdown:** Sending `SIGTERM` to `sw-guestd --expose-local ...` stops accepting new
   connections, drains active streams, and exits `0`.

## Teardown and revocation

Stop the reverse forwarder (`SIGTERM`) and revoke any temporary broker grant when the session ends:

```sh
sw mcp call access.revoke.v1 \
  '{"destination":"gitlab","machine":"firecracker/<machine>"}' \
  --key revoke-<machine>-gitlab
```

## Related guides

- [Broker channels](../runtime/execution/broker-channels.md)
- [Agent logins in VMs](agent-auth.md)
- [Fast agent workspace plan](../cli/exec.md)
- Agent proposal
- [Rust guest agent](../../guest/sw-guestd/README.md)
